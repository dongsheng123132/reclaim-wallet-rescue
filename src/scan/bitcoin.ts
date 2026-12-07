// Bitcoin 只读扫描 —— Esplora 地址余额，无需 key
import { httpJson } from "../net/http.js";
import type { ScanResult } from "../core/types.js";

interface EsploraAddress {
  chain_stats: { funded_txo_sum: number; spent_txo_sum: number };
}

export async function scanBtc(address: string, timeoutMs: number | AbortSignal = 10000): Promise<ScanResult> {
  const fetchedAt = new Date().toISOString();
  const endpoints = [
    [process.env.BTC_API_URL?.trim(), "BTC_API_URL"],
    ["https://blockstream.info/api/address", "blockstream.info"],
    ["https://mempool.space/api/address", "mempool.space"],
  ] as const;
  const tried = new Set<string>();
  for (const [endpoint, source] of endpoints) {
    if (typeof timeoutMs !== "number" && timeoutMs.aborted) break;
    if (!endpoint) continue;
    const prefix = endpoint.replace(/\/+$/, "");
    if (tried.has(prefix)) continue;
    tried.add(prefix);
    try {
      const data = await httpJson<EsploraAddress>(prefix + "/" + encodeURIComponent(address), timeoutMs);
      const { funded_txo_sum: funded, spent_txo_sum: spent } = data.chain_stats;
      if (!Number.isSafeInteger(funded) || !Number.isSafeInteger(spent) || spent < 0 || funded < spent) continue;
      return {
        address, chain: "btc", fetchedAt, source,
        balances: [{ chain: "btc", symbol: "BTC", amount: (funded - spent) / 1e8, decimals: 8 }],
      };
    } catch {
      // Try the next data source.
    }
  }
  return {
    address, chain: "btc", fetchedAt, source: "Esplora", balances: [],
    error: "BTC 数据源不可达（blockstream/mempool 都失败）",
  };
}
