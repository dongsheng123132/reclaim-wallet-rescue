// 代币风险标记 —— GoPlus token_security（免 key，有限速）
// 只读风险提示，绝不与风险合约交互。保守判定，避免误伤主流币。

import { httpJson } from "../net/http.js";

export type RiskLevel = "ok" | "warn" | "danger";

export interface TokenRisk {
  level: RiskLevel;
  flags: string[]; // 命中的风险点（中文，可直接展示）
  name?: string;
}

// 我们的 chainKey -> GoPlus chainId
export const GOPLUS_CHAIN_ID: Record<string, string> = {
  ethereum: "1",
  bsc: "56",
  arbitrum: "42161",
  optimism: "10",
  base: "8453",
  polygon: "137",
  avalanche: "43114",
  linea: "59144",
  scroll: "534352",
  blast: "81457",
  gnosis: "100",
  celo: "42220",
  mantle: "5000",
  fantom: "250",
  sonic: "146",
  moonbeam: "1284",
  cronos: "25",
  metis: "1088",
  sei: "1329",
  opbnb: "204",
  mode: "34443",
  zora: "7777777",
  taiko: "167000",
  unichain: "130",
  berachain: "80094",
};

interface GpToken {
  token_name?: string;
  is_honeypot?: string;
  cannot_sell_all?: string;
  cannot_buy?: string;
  is_open_source?: string;
  is_proxy?: string;
  is_mintable?: string;
  buy_tax?: string;
  sell_tax?: string;
  is_in_dex?: string;
  transfer_pausable?: string;
  is_blacklisted?: string;
  selfdestruct?: string;
}

interface GpResp {
  code: number;
  message: string;
  result: Record<string, GpToken>;
}

function num(s?: string): number {
  const n = Number(s);
  return Number.isFinite(n) ? n : 0;
}
const yes = (s?: string) => s === "1";

/** 把 GoPlus 原始字段折成风险等级 + 中文风险点 */
export function classify(t: GpToken): TokenRisk {
  const flags: string[] = [];
  let danger = false;
  let warn = false;

  // —— danger：真正卖不掉/会归零的 ——
  if (yes(t.is_honeypot)) { flags.push("貔貅盘（疑似无法卖出）"); danger = true; }
  if (yes(t.cannot_sell_all)) { flags.push("无法全部卖出"); danger = true; }
  if (yes(t.selfdestruct)) { flags.push("合约可自毁"); danger = true; }
  if (t.is_in_dex === "0") { flags.push("无 DEX 流动性"); danger = true; } // 基本卖不掉

  const sell = num(t.sell_tax), buy = num(t.buy_tax);
  if (sell >= 0.5 || buy >= 0.5) { flags.push(`极高税率(买${pct(buy)}/卖${pct(sell)})`); danger = true; }
  else if (sell >= 0.1 || buy >= 0.1) { flags.push(`高税率(买${pct(buy)}/卖${pct(sell)})`); warn = true; }

  // —— warn：值得留意但未必是骗局 ——
  if (yes(t.cannot_buy)) { flags.push("无法买入"); warn = true; }
  if (t.is_open_source === "0") { flags.push("合约未开源"); warn = true; }

  // —— 纯提示：中心化稳定币(USDT/USDC)也有这些属性，不单独定级，避免误伤 ——
  if (yes(t.transfer_pausable)) flags.push("转账可被暂停");
  if (yes(t.is_mintable)) flags.push("可增发");
  if (yes(t.is_proxy)) flags.push("可升级代理合约");
  if (yes(t.is_blacklisted)) flags.push("含黑名单功能");

  const level: RiskLevel = danger ? "danger" : warn ? "warn" : "ok";
  return { level, flags, name: t.token_name };
}
function pct(x: number): string {
  return Math.round(x * 100) + "%";
}

/** 查一条链上多个合约的风险，返回 合约(小写) -> TokenRisk
 *  注意：GoPlus 多地址批量常返回不全，故逐个查询（并发上限 4，兼顾可靠与限速）。 */
export async function checkTokens(
  chainKey: string,
  contracts: string[],
  timeoutMs = 10000,
): Promise<Map<string, TokenRisk>> {
  const out = new Map<string, TokenRisk>();
  const chainId = GOPLUS_CHAIN_ID[chainKey];
  const uniq = [...new Set(contracts.map((c) => c.toLowerCase()))];
  if (!chainId || uniq.length === 0) return out;

  const CONC = 4;
  for (let i = 0; i < uniq.length; i += CONC) {
    const batch = uniq.slice(i, i + CONC);
    await Promise.all(
      batch.map(async (addr) => {
        try {
          const url = `https://api.gopluslabs.io/api/v1/token_security/${chainId}?contract_addresses=${addr}`;
          const data = await httpJson<GpResp>(url, timeoutMs);
          if (data.code !== 1 || !data.result) return;
          const t = data.result[addr] ?? Object.values(data.result)[0];
          if (t) out.set(addr, classify(t));
        } catch {
          // 单个查不到不阻断整体
        }
      }),
    );
  }
  return out;
}
