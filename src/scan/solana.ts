// Solana 只读扫描 —— JSON-RPC getBalance（原生 SOL）
import { alchemyKey } from "./tokens.js";
import { httpPostJson } from "../net/http.js";
import type { ScanResult } from "../core/types.js";

interface RpcResp {
  result?: { value: number };
  error?: { message: string };
}

export async function scanSol(address: string, timeoutMs: number | AbortSignal = 10000): Promise<ScanResult> {
  const fetchedAt = new Date().toISOString();
  const endpoints = new Set([
    process.env.SOL_RPC_URL?.trim(),
    "https://solana-rpc.publicnode.com",
    "https://api.mainnet-beta.solana.com",
  ]);
  for (const endpoint of endpoints) {
    if (typeof timeoutMs !== "number" && timeoutMs.aborted) break;
    if (!endpoint) continue;
    try {
      const data = await httpPostJson<RpcResp>(
        endpoint,
        { jsonrpc: "2.0", id: 1, method: "getBalance", params: [address] },
        typeof timeoutMs === "number" ? timeoutMs : AbortSignal.any([timeoutMs, AbortSignal.timeout(2600)]), process.env.SOL_PROXY?.trim() || undefined,
      );
      const lamports = data.result?.value;
      if (data.error || typeof lamports !== "number" || !Number.isInteger(lamports) || lamports < 0) continue;
      return {
        address, chain: "sol", fetchedAt, source: "Solana RPC",
        balances: [{ chain: "sol", symbol: "SOL", amount: lamports / 1e9, decimals: 9 }],
      };
    } catch {
      // Try the next RPC.
    }
  }
  return {
    address, chain: "sol", fetchedAt, source: "Solana RPC", balances: [],
    error: "SOL 数据源不可达（所有 RPC 均失败）",
  };
}

export const SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const SPL_TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

interface SplAccount {
  account: { data: { parsed: { info: {
    mint: string;
    state: string;
    tokenAmount: { uiAmountString: string; decimals: number };
  } } } };
}

export async function scanSpl(address: string, programId: string, signal: AbortSignal): Promise<ScanResult> {
  const key = alchemyKey();
  const endpoints = new Set([
    process.env.SOL_RPC_URL?.trim(),
    key ? `https://solana-mainnet.g.alchemy.com/v2/${key}` : undefined,
    "https://api.mainnet-beta.solana.com",
  ]);
  const result: ScanResult = { address, chain: "sol", fetchedAt: new Date().toISOString(), source: "Solana RPC", balances: [] };
  for (const endpoint of endpoints) {
    if (signal.aborted) break;
    if (!endpoint) continue;
    try {
      const data = await httpPostJson<{ error?: unknown; result?: { value: SplAccount[] } }>(
        endpoint,
        { jsonrpc: "2.0", id: 1, method: "getTokenAccountsByOwner", params: [
          address, { programId }, { encoding: "jsonParsed", commitment: "confirmed" },
        ] },
        AbortSignal.any([signal, AbortSignal.timeout(2600)]), process.env.SOL_PROXY?.trim() || undefined,
      );
      if (data.error || !Array.isArray(data.result?.value)) continue;
      const balances = new Map<string, ScanResult["balances"][number]>();
      for (const row of data.result.value) {
        const { mint, state, tokenAmount } = row.account.data.parsed.info;
        const amount = Number(tokenAmount.uiAmountString);
        if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(mint) ||
            !/^\d+(?:\.\d+)?$/.test(tokenAmount.uiAmountString) ||
            !Number.isFinite(amount) || !Number.isInteger(tokenAmount.decimals)) {
          throw new Error("SPL 代币账户格式无效");
        }
        if (amount === 0) continue;
        const balance = balances.get(mint);
        const frozen = state === "frozen" || undefined;
        if (balance) {
          balance.amount += amount;
          balance.frozen ||= frozen;
        } else {
          balances.set(mint, {
            chain: "sol", symbol: `SPL(${mint.slice(0, 8)})`, contract: mint,
            amount, decimals: tokenAmount.decimals, frozen,
          });
        }
      }
      return { ...result, balances: [...balances.values()] };
    } catch {
      // Try the next RPC within the same deadline.
    }
  }
  return { ...result, error: "getTokenAccountsByOwner 查询失败（所有可用 RPC 均未返回有效数据）" };
}
