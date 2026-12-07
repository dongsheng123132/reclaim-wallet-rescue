// NFT 持仓发现 —— Alchemy NFT API v3 getNFTsForOwner
// 需 ALCHEMY_API_KEY；无则跳过。返回持有数量 + 按合集聚合(带地板价)。

import { httpJson } from "../net/http.js";
import { alchemyKey, ALCHEMY_NET } from "./tokens.js";

export interface NftCollection {
  name: string;
  contract: string;
  count: number;
  floorEth?: number;
}
export interface NftSummary {
  total: number;
  collections: NftCollection[];
}

interface AlchemyNftResp {
  ownedNfts?: {
    contract?: {
      address?: string;
      name?: string;
      openSeaMetadata?: { collectionName?: string; floorPrice?: number };
    };
  }[];
  totalCount?: number;
}

/** 发现某地址在某 EVM 链上的 NFT 持仓摘要；无 Alchemy key 返回 null */
export async function discoverNfts(chainKey: string, address: string, timeoutMs = 10000): Promise<NftSummary | null> {
  const key = alchemyKey();
  const net = ALCHEMY_NET[chainKey];
  if (!key || !net) return null;
  const url =
    `https://${net}.g.alchemy.com/nft/v3/${key}/getNFTsForOwner` +
    `?owner=${encodeURIComponent(address)}&withMetadata=true&pageSize=100`;
  let data: AlchemyNftResp;
  try {
    data = await httpJson<AlchemyNftResp>(url, timeoutMs);
  } catch {
    return { total: 0, collections: [] };
  }
  const owned = data.ownedNfts ?? [];
  const byContract = new Map<string, NftCollection>();
  for (const n of owned) {
    const c = n.contract?.address?.toLowerCase() ?? "?";
    const name = n.contract?.openSeaMetadata?.collectionName || n.contract?.name || c.slice(0, 10);
    const floor = n.contract?.openSeaMetadata?.floorPrice;
    const e = byContract.get(c) ?? { name, contract: c, count: 0, floorEth: typeof floor === "number" ? floor : undefined };
    e.count++;
    byContract.set(c, e);
  }
  const collections = [...byContract.values()].sort((a, b) => b.count - a.count).slice(0, 10);
  return { total: data.totalCount ?? owned.length, collections };
}
