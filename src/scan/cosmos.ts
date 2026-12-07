import type { ScanResult } from "../core/types.js";
import { httpJson } from "../net/http.js";

export async function scanCosmos(address: string, timeoutMs: number | AbortSignal): Promise<ScanResult> {
  const endpoints = new Set([
    process.env.COSMOS_REST_URL?.trim().replace(/\/+$/, ""),
    "https://cosmos-rest.publicnode.com",
    "https://cosmos-api.polkachu.com",
  ]);
  for (const endpoint of endpoints) {
    if (typeof timeoutMs !== "number" && timeoutMs.aborted) break;
    if (!endpoint) continue;
    try {
      const result = await httpJson<{ balance?: { amount?: string } }>(
        `${endpoint}/cosmos/bank/v1beta1/balances/${encodeURIComponent(address)}/by_denom?denom=uatom`,
        typeof timeoutMs === "number" ? timeoutMs : AbortSignal.any([timeoutMs, AbortSignal.timeout(2600)]),
      );
      const raw = result.balance?.amount;
      if (typeof raw !== "string" || !/^\d+$/.test(raw) || !Number.isFinite(Number(raw))) continue;
      return {
        address, chain: "cosmos", fetchedAt: new Date().toISOString(), source: "Cosmos Hub REST",
        balances: [{ chain: "cosmos", symbol: "ATOM", amount: Number(raw) / 1e6, decimals: 6 }],
      };
    } catch {
      // Try the next REST endpoint.
    }
  }
  return {
    address, chain: "cosmos", fetchedAt: new Date().toISOString(), source: "Cosmos Hub REST",
    balances: [], error: "Cosmos 数据源不可达（所有 REST 端点均失败）",
  };
}
