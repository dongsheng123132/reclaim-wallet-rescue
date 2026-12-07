// Tron 只读扫描 —— TronGrid v1 accounts（无需 key，低频免费）
// 覆盖 TRX 原生币 + 主流 TRC20（USDT/USDC，Tron 上 USDT 是收款/归集主力）。
import { httpJson } from "../net/http.js";
import type { ScanResult, TokenBalance } from "../core/types.js";

// 已知 TRC20：合约 -> {symbol, decimals}
const KNOWN_TRC20: Record<string, { symbol: string; decimals: number }> = {
  TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t: { symbol: "USDT", decimals: 6 },
  TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8: { symbol: "USDC", decimals: 6 },
};

interface TronAcct {
  data?: { balance?: number; trc20?: Record<string, string>[] }[];
}

export async function scanTron(address: string, timeoutMs = 10000): Promise<ScanResult> {
  const fetchedAt = new Date().toISOString();
  const url = `https://api.trongrid.io/v1/accounts/${encodeURIComponent(address)}`;
  try {
    const data = await httpJson<TronAcct>(url, timeoutMs);
    const acct = data.data?.[0];
    const balances: TokenBalance[] = [{ chain: "tron", symbol: "TRX", amount: (acct?.balance ?? 0) / 1e6, decimals: 6 }];
    for (const entry of acct?.trc20 ?? []) {
      for (const [contract, raw] of Object.entries(entry)) {
        const known = KNOWN_TRC20[contract];
        if (!known) continue; // 只认已知主流 TRC20，避免垃圾币噪音
        const amount = Number(raw) / 10 ** known.decimals;
        if (amount > 0) balances.push({ chain: "tron", symbol: known.symbol, contract, amount, decimals: known.decimals });
      }
    }
    return { address, chain: "tron", balances, fetchedAt, source: "TronGrid" };
  } catch (e) {
    return { address, chain: "tron", balances: [], fetchedAt, source: "TronGrid", error: e instanceof Error ? e.message : String(e) };
  }
}
