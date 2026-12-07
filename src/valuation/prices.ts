// 价格源 —— DefiLlama coins API（免费无 key，长尾覆盖好）
// 宁可查不到也不虚报：拿不到价格的返回 undefined，上游按 0 计。

import { httpJson } from "../net/http.js";

const LLAMA = "https://coins.llama.fi/prices/current/";

// 原生币 -> DefiLlama coin id
export const NATIVE_LLAMA_ID: Record<string, string> = {
  ETH: "coingecko:ethereum",
  DOGE: "coingecko:dogecoin",
  BTC: "coingecko:bitcoin",
  SOL: "coingecko:solana",
  BNB: "coingecko:binancecoin",
  // Polygon 已从 MATIC 改名 POL；matic-network 已无当前价，用 polygon-ecosystem-token
  POL: "coingecko:polygon-ecosystem-token",
  MATIC: "coingecko:polygon-ecosystem-token",
  AVAX: "coingecko:avalanche-2",
  XDAI: "coingecko:xdai",
  CELO: "coingecko:celo",
  MNT: "coingecko:mantle",
  FTM: "coingecko:fantom",
  GLMR: "coingecko:moonbeam",
  CRO: "coingecko:crypto-com-chain",
  METIS: "coingecko:metis-token",
  SEI: "coingecko:sei-network",
  S: "coingecko:sonic-3",
  BERA: "coingecko:berachain-bera",
  TRX: "coingecko:tron",
  SUI: "coingecko:sui",
  ATOM: "coingecko:cosmos",
};

/** EVM ERC20 -> DefiLlama id：chainKey:contract（chainKey 用 llama 的命名） */
export const LLAMA_CHAIN_KEY: Record<string, string> = {
  ethereum: "ethereum",
  arbitrum: "arbitrum",
  optimism: "optimism",
  base: "base",
  polygon: "polygon",
  bsc: "bsc",
  avalanche: "avax",
  linea: "linea",
  zksync: "era",
  scroll: "scroll",
  blast: "blast",
  gnosis: "xdai",
  celo: "celo",
  mantle: "mantle",
  fantom: "fantom",
  sonic: "sonic",
  moonbeam: "moonbeam",
  cronos: "cronos",
  metis: "metis",
  sei: "sei",
  opbnb: "op_bnb",
  mode: "mode",
  zora: "zora",
  taiko: "taiko",
  unichain: "unichain",
  berachain: "berachain",
};

interface LlamaResp {
  coins: Record<string, { price: number; symbol?: string; confidence?: number }>;
}

/** 批量查价：传入 llama coin id 列表，返回 id -> priceUsd */
export async function getPrices(ids: string[], timeoutMs = 10000): Promise<Map<string, number>> {
  const out = new Map<string, number>();
  const uniq = [...new Set(ids)].filter(Boolean);
  if (uniq.length === 0) return out;
  const url = LLAMA + encodeURIComponent(uniq.join(","));
  const data = await httpJson<LlamaResp>(url, timeoutMs);
  for (const [id, v] of Object.entries(data.coins ?? {})) {
    if (typeof v.price === "number") out.set(id, v.price);
  }
  return out;
}

export function nativeLlamaId(symbol: string): string | undefined {
  return NATIVE_LLAMA_ID[symbol.toUpperCase()];
}

export function erc20LlamaId(chainKey: string, contract: string): string | undefined {
  const key = LLAMA_CHAIN_KEY[chainKey];
  return key ? `${key}:${contract.toLowerCase()}` : undefined;
}
