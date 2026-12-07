// 长尾币全量发现 —— Alchemy alchemy_getTokenBalances 列出钱包持有的所有 ERC20
// 再用 viem multicall 现场取 symbol/decimals。需 ALCHEMY_API_KEY(免费额度足够)；
// 未配则回退到固定主流币列表(见 evm.ts)。发现的代币自动进入查价/风险/净回收流程。

import { formatUnits, erc20Abi, type Address, type PublicClient } from "viem";
import { httpPostJson } from "../net/http.js";
import type { TokenBalance } from "../core/types.js";

// chainKey -> Alchemy 网络子域
export const ALCHEMY_NET: Record<string, string> = {
  ethereum: "eth-mainnet",
  arbitrum: "arb-mainnet",
  optimism: "opt-mainnet",
  base: "base-mainnet",
  polygon: "polygon-mainnet",
  bsc: "bnb-mainnet",
  avalanche: "avax-mainnet",
  linea: "linea-mainnet",
  scroll: "scroll-mainnet",
  blast: "blast-mainnet",
  // zkSync Era：Alchemy 子域是 zksync-mainnet（实测 2026-12-02：能列出 USDC.e 与空投币，
  // 不配这条的话 zkSync 上的 ERC20 完全发现不了 —— 归集器会漏掉 USDC.e）。
  zksync: "zksync-mainnet",
};

export function alchemyKey(): string | undefined {
  return process.env.ALCHEMY_API_KEY?.trim() || undefined;
}
export function hasAlchemy(): boolean {
  return !!alchemyKey();
}

interface TokenBalancesResp {
  result?: { tokenBalances: { contractAddress: string; tokenBalance: string | null }[]; pageKey?: string };
  error?: { message: string };
}

/** 用 Alchemy 列出某地址非零 ERC20（返回 合约 + 原始余额），最多 cap 个 */
async function discoverErc20(
  chainKey: string,
  address: string,
  timeoutMs: number | AbortSignal,
  cap: number,
  onIncomplete?: (message: string) => void,
): Promise<{ contract: string; rawBalance: bigint }[]> {
  const key = alchemyKey();
  const net = ALCHEMY_NET[chainKey];
  if (!key || !net) return [];
  const url = `https://${net}.g.alchemy.com/v2/${key}`;
  const out: { contract: string; rawBalance: bigint }[] = [];
  const pages = new Set<string>();
  let pageKey: string | undefined;
  do {
    const data = await httpPostJson<TokenBalancesResp>(
      url,
      { jsonrpc: "2.0", id: 1, method: "alchemy_getTokenBalances",
        params: [address, "erc20", ...(pageKey ? [{ pageKey }] : [])] },
      timeoutMs,
    );
    if (data.error) throw new Error(`Alchemy 代币查询失败: ${data.error.message ?? JSON.stringify(data.error)}`);
    if (!Array.isArray(data.result?.tokenBalances)) throw new Error("Alchemy 代币查询返回无效结果");
    for (const t of data.result.tokenBalances) {
      if (t.tokenBalance === null) {
        onIncomplete?.("部分 ERC20 余额查询失败");
        continue;
      }
      try {
        const rawBalance = BigInt(t.tokenBalance);
        if (rawBalance > 0n) {
          if (out.length === cap) {
            onIncomplete?.(`ERC20 发现达到上限（${cap} 项）`);
            return out;
          }
          out.push({ contract: t.contractAddress, rawBalance });
        }
      } catch {
        onIncomplete?.("部分 ERC20 余额格式无效");
      }
    }
    pageKey = onIncomplete ? data.result.pageKey : undefined;
    if (pageKey && pages.has(pageKey)) throw new Error("Alchemy 代币分页游标重复");
    if (pageKey) pages.add(pageKey);
  } while (pageKey);

  return out;
}

export interface RawErc20 {
  contract: string;
  symbol: string;
  decimals: number;
  raw: bigint; // 原始最小单位余额（精确，用于归集）
}

/**
 * 全量发现某地址在某 EVM 链上的 ERC20 原始余额（含 symbol/decimals）。
 * 无 Alchemy key 时返回 null（调用方回退固定列表）。
 */
export async function discoverRawErc20(
  client: PublicClient,
  chainKey: string,
  address: string,
  timeoutMs: number | AbortSignal = 10000,
  cap = 60,
  onIncomplete?: (message: string) => void,
): Promise<RawErc20[] | null> {
  if (!hasAlchemy()) return null;
  const discovered = await discoverErc20(chainKey, address, timeoutMs, cap, onIncomplete);
  if (discovered.length === 0) return [];

  const calls = discovered.flatMap((d) => [
    { address: d.contract as Address, abi: erc20Abi, functionName: "symbol" as const },
    { address: d.contract as Address, abi: erc20Abi, functionName: "decimals" as const },
  ]);
  if (typeof timeoutMs !== "number") timeoutMs.throwIfAborted();
  const meta = await client.multicall({
    contracts: calls, allowFailure: true,
    ...(typeof timeoutMs === "number" ? {} : { batchSize: 0 }),
  });
  if (typeof timeoutMs !== "number" && meta.every(entry => entry.status === "failure")) {
    throw new Error("ERC20 元数据查询失败");
  }

  const out: RawErc20[] = [];
  for (let i = 0; i < discovered.length; i++) {
    const symRes = meta[i * 2];
    const decRes = meta[i * 2 + 1];
    if (decRes?.status !== "success") {
      onIncomplete?.("部分 ERC20 精度查询失败");
      continue;
    }
    out.push({
      contract: discovered[i].contract,
      symbol: symRes?.status === "success" ? String(symRes.result) : "?",
      decimals: Number(decRes.result),
      raw: discovered[i].rawBalance,
    });
  }
  return out;
}

/**
 * 发现 ERC20 余额并换算为人类可读（扫描用）。无 Alchemy key 返回 null。
 */
export async function discoverTokenBalances(
  client: PublicClient,
  chainKey: string,
  address: string,
  timeoutMs: number | AbortSignal = 10000,
  cap = 60,
  onIncomplete?: (message: string) => void,
): Promise<TokenBalance[] | null> {
  const raw = await discoverRawErc20(client, chainKey, address, timeoutMs, cap, onIncomplete);
  if (raw === null) return null;
  return raw
    .map((r) => ({
      chain: "eth" as const,
      symbol: r.symbol,
      contract: r.contract,
      amount: Number(formatUnits(r.raw, r.decimals)),
      decimals: r.decimals,
    }))
    .filter((b) => b.amount > 0);
}
