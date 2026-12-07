// Dogecoin 余额查询 —— 热侧（只发地址）。
//
// 数据源选 dogechain.info：无需 key，返回 { balance: "1.74516", ... }。
// 2026-12-01 实测：blockchair 免费档对该地址直接 430 限流，dogechain.info 稳定。
//
// 注意：这是"最近一次成功查询"的口径 —— 它只返回余额数字，不返回 UTXO 明细，
// 所以本模块不声称能算手续费/净回收；那些留给 BTC 那套 Esplora 逻辑。

import { httpJson } from "../net/http.js";
import type { ScanResult, TokenBalance } from "../core/types.js";

const BASE = "https://dogechain.info/api/v1/address/balance/";

interface DogeBalanceResp {
  balance?: string;
  confirmed?: string;
  unconfirmed?: string;
  success?: number;
  error?: string;
}

export async function scanDoge(address: string, timeoutMs: number | AbortSignal = 15000): Promise<ScanResult> {
  const fetchedAt = new Date().toISOString();
  try {
    const data = await httpJson<DogeBalanceResp>(BASE + encodeURIComponent(address), timeoutMs);
    if (data.error || (data.success !== undefined && data.success !== 1)) throw new Error("DOGE 数据源返回错误");
    const raw = data.confirmed ?? data.balance;
    if (typeof raw !== "string" || !/^\d+(?:\.\d+)?$/.test(raw)) throw new Error("DOGE 数据源未返回余额");
    // 用 unconfirmed 参与合计：确认中的钱也是你的钱，但不能假装它已经可用
    const confirmed = Number(raw);
    const unconfirmed = Number(data.unconfirmed ?? 0);
    const total = confirmed + unconfirmed;
    if (!Number.isFinite(total) || total < 0) throw new Error("DOGE 数据源返回无效余额");
    const balances: TokenBalance[] = [{ chain: "doge", symbol: "DOGE", amount: total, decimals: 8 }];
    return { address, chain: "doge", balances, fetchedAt, source: "dogechain.info" };
  } catch (e) {
    return {
      address,
      chain: "doge",
      balances: [],
      fetchedAt,
      source: "dogechain.info",
      error: e instanceof Error ? e.message : String(e),
    };
  }
}
